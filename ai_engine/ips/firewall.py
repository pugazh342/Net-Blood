"""Cross-platform firewall adapters for IPS enforcement.

The default :class:`DryRunAdapter` never touches the operating system. Set
``AI_NIDS_IPS_FIREWALL=nft`` (Linux) or ``AI_NIDS_IPS_FIREWALL=netsh``
(Windows) to execute real commands. The command builders are pure and unit
tested so adapter behaviour is verifiable without changing a host firewall.
"""

from __future__ import annotations

import os
import subprocess
from typing import Any


def sanitize_rule_name(target: str) -> str:
    return "".join(ch if ch.isalnum() else "-" for ch in target).strip("-")


def nft_add_args(target: str, ttl_seconds: int) -> list[str]:
    spec = f"{{ {target} timeout {int(ttl_seconds)}s }}"
    return ["nft", "add", "element", "inet", "netblood", "nb_block_src", spec]


def nft_delete_args(target: str) -> list[str]:
    spec = f"{{ {target} }}"
    return ["nft", "delete", "element", "inet", "netblood", "nb_block_src", spec]


def netsh_rule_name(target: str, direction: str) -> str:
    return f"NetBlood-Block-{sanitize_rule_name(target)}-{direction}"


def netsh_add_args(target: str, direction: str) -> list[str]:
    return [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={netsh_rule_name(target, direction)}",
        f"dir={direction}", "action=block", f"remoteip={target}",
        "enable=yes", "profile=any",
    ]


def netsh_delete_args(target: str, direction: str) -> list[str]:
    return [
        "netsh", "advfirewall", "firewall", "delete", "rule",
        f"name={netsh_rule_name(target, direction)}",
    ]


class FirewallAdapter:
    name = "base"

    def block(self, target: str, ttl_seconds: int) -> str:
        raise NotImplementedError

    def unblock(self, target: str) -> None:
        raise NotImplementedError


class DryRunAdapter(FirewallAdapter):
    name = "dry-run"

    def __init__(self) -> None:
        self.applied: list[tuple[str, int]] = []
        self.revoked: list[str] = []

    def block(self, target: str, ttl_seconds: int) -> str:
        self.applied.append((target, ttl_seconds))
        return f"dryrun:{target}:{ttl_seconds}"

    def unblock(self, target: str) -> None:
        self.revoked.append(target)


class NftAdapter(FirewallAdapter):
    name = "nftables"

    def block(self, target: str, ttl_seconds: int) -> str:
        result = subprocess.run(nft_add_args(target, ttl_seconds), capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "nft add element failed")
        return f"nft:nb_block_src:{target}"

    def unblock(self, target: str) -> None:
        result = subprocess.run(nft_delete_args(target), capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "nft delete element failed")


class WindowsFirewallAdapter(FirewallAdapter):
    name = "windows-firewall"

    def block(self, target: str, ttl_seconds: int) -> str:
        for direction in ("in", "out"):
            result = subprocess.run(netsh_add_args(target, direction), capture_output=True, text=True)
            if result.returncode != 0:
                raise RuntimeError(result.stderr.strip() or f"netsh add rule ({direction}) failed")
        return f"winfw:{sanitize_rule_name(target)}"

    def unblock(self, target: str) -> None:
        for direction in ("in", "out"):
            result = subprocess.run(netsh_delete_args(target, direction), capture_output=True, text=True)
            if result.returncode != 0:
                raise RuntimeError(result.stderr.strip() or f"netsh delete rule ({direction}) failed")


def get_adapter() -> FirewallAdapter:
    kind = os.getenv("AI_NIDS_IPS_FIREWALL", "dry-run").strip().lower()
    if kind == "nft":
        return NftAdapter()
    if kind in ("netsh", "windows", "windows-firewall"):
        return WindowsFirewallAdapter()
    return DryRunAdapter()
