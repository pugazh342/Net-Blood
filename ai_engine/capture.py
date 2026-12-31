"""Offline PCAP parsing and bidirectional flow extraction.

This module is the executable reference for the Rust capture engine's stable
54-feature contract. It intentionally uses only the Python standard library so
PCAP replay and tests do not require root privileges or a live capture device.
Live interface capture remains a Rust/libpcap or Npcap responsibility.
"""

from __future__ import annotations

import ipaddress
import math
import struct
from dataclasses import dataclass, field
from typing import Iterator

from .schema import FEATURE_COUNT


@dataclass(frozen=True)
class Packet:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    packet_len: int
    payload_len: int
    window_size: int = 0
    flags: int = 0

    @property
    def fin(self) -> bool:
        return bool(self.flags & 0x01)

    @property
    def syn(self) -> bool:
        return bool(self.flags & 0x02)

    @property
    def rst(self) -> bool:
        return bool(self.flags & 0x04)

    @property
    def psh(self) -> bool:
        return bool(self.flags & 0x08)

    @property
    def ack(self) -> bool:
        return bool(self.flags & 0x10)

    @property
    def urg(self) -> bool:
        return bool(self.flags & 0x20)

    @property
    def ece(self) -> bool:
        return bool(self.flags & 0x40)

    @property
    def cwe(self) -> bool:
        return bool(self.flags & 0x80)


def _endpoint(ip: str, port: int) -> tuple[bytes, int]:
    return ipaddress.ip_address(ip).packed, port


def _flow_key(packet: Packet) -> tuple[str, str, int, int, int]:
    forward = _endpoint(packet.src_ip, packet.src_port) <= _endpoint(packet.dst_ip, packet.dst_port)
    if forward:
        return packet.src_ip, packet.dst_ip, packet.src_port, packet.dst_port, packet.protocol
    return packet.dst_ip, packet.src_ip, packet.dst_port, packet.src_port, packet.protocol


def _protocol_name(protocol: int) -> str:
    return {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPV6"}.get(protocol, str(protocol))


def _format_endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def _transport_packet(
    data: bytes,
    offset: int,
    ip_start: int,
    ip_end: int,
    protocol: int,
    src_ip: str,
    dst_ip: str,
    timestamp: float,
) -> Packet | None:
    packet_len = max(0, ip_end - ip_start)
    if protocol == 6:  # TCP
        if ip_end < offset + 20:
            return None
        header_len = ((data[offset + 12] >> 4) & 0x0F) * 4
        if header_len < 20 or ip_end < offset + header_len:
            return None
        src_port, dst_port = struct.unpack_from("!HH", data, offset)
        window_size = struct.unpack_from("!H", data, offset + 14)[0]
        flags = data[offset + 13]
        payload_len = max(0, ip_end - offset - header_len)
        return Packet(timestamp, src_ip, dst_ip, src_port, dst_port, protocol, packet_len, payload_len, window_size, flags)
    if protocol == 17:  # UDP
        if ip_end < offset + 8:
            return None
        src_port, dst_port, udp_len = struct.unpack_from("!HHH", data, offset)
        payload_end = min(ip_end, offset + udp_len) if udp_len >= 8 else ip_end
        payload_len = max(0, payload_end - offset - 8)
        return Packet(timestamp, src_ip, dst_ip, src_port, dst_port, protocol, packet_len, payload_len)
    if protocol in (1, 58):  # ICMP / ICMPv6
        if ip_end < offset + 8:
            return None
        payload_len = max(0, ip_end - offset - 8)
        return Packet(timestamp, src_ip, dst_ip, 0, 0, protocol, packet_len, payload_len)
    return None


def _parse_ipv4(data: bytes, offset: int, timestamp: float) -> Packet | None:
    if len(data) < offset + 20 or data[offset] >> 4 != 4:
        return None
    header_len = (data[offset] & 0x0F) * 4
    if header_len < 20 or len(data) < offset + header_len:
        return None
    total_len = struct.unpack_from("!H", data, offset + 2)[0]
    if total_len < header_len:
        return None
    ip_end = min(len(data), offset + total_len)
    if ip_end < offset + header_len:
        return None
    # Non-first fragments do not contain a transport header.
    fragment = struct.unpack_from("!H", data, offset + 6)[0]
    if fragment & 0x1FFF:
        return None
    protocol = data[offset + 9]
    src_ip = str(ipaddress.IPv4Address(data[offset + 12:offset + 16]))
    dst_ip = str(ipaddress.IPv4Address(data[offset + 16:offset + 20]))
    return _transport_packet(data, offset + header_len, offset, ip_end, protocol, src_ip, dst_ip, timestamp)


def _parse_ipv6(data: bytes, offset: int, timestamp: float) -> Packet | None:
    if len(data) < offset + 40 or data[offset] >> 4 != 6:
        return None
    payload_len = struct.unpack_from("!H", data, offset + 4)[0]
    ip_end = min(len(data), offset + 40 + payload_len)
    if ip_end < offset + 40:
        return None
    protocol = data[offset + 6]
    # Extension headers are deliberately not interpreted as transport packets.
    if protocol not in (1, 6, 17, 58):
        return None
    src_ip = str(ipaddress.IPv6Address(data[offset + 8:offset + 24]))
    dst_ip = str(ipaddress.IPv6Address(data[offset + 24:offset + 40]))
    return _transport_packet(data, offset + 40, offset, ip_end, protocol, src_ip, dst_ip, timestamp)


def parse_packet(data: bytes, linktype: int, timestamp: float) -> Packet | None:
    """Parse one Ethernet, raw-IP, or Linux-cooked capture frame."""

    if linktype == 1:  # Ethernet
        if len(data) < 14:
            return None
        ether_type = struct.unpack_from("!H", data, 12)[0]
        offset = 14
        while ether_type in (0x8100, 0x88A8):
            if len(data) < offset + 4:
                return None
            ether_type = struct.unpack_from("!H", data, offset + 2)[0]
            offset += 4
    elif linktype == 101:  # Raw IP
        if not data:
            return None
        offset = 0
        ether_type = 0x0800 if data[0] >> 4 == 4 else 0x86DD
    elif linktype == 113:  # Linux cooked capture v1
        if len(data) < 16:
            return None
        ether_type = struct.unpack_from("!H", data, 14)[0]
        offset = 16
    else:
        raise ValueError(f"Unsupported PCAP link type: {linktype}")

    if ether_type == 0x0800:
        return _parse_ipv4(data, offset, timestamp)
    if ether_type == 0x86DD:
        return _parse_ipv6(data, offset, timestamp)
    return None


PCAPNG_SHB_TYPE = 0x0A0D0D0A
_PCAPNG_SUPPORTED_LINKTYPES = (1, 101, 113)


def _pcapng_section_endian(data: bytes, offset: int) -> str:
    """Return the struct endian character for a Section Header Block."""

    byte_order = data[offset + 8:offset + 12]
    if byte_order == b"\x1a\x2b\x3c\x4d":
        return ">"
    if byte_order == b"\x4d\x3c\x2b\x1a":
        return "<"
    raise ValueError("Invalid PCAPng Section Header byte-order magic")


def _pcapng_timestamp_units(options: bytes, endian: str) -> int:
    """Read the if_tsresol option (code 9); return timestamp units per second."""

    position = 0
    while position + 4 <= len(options):
        code, length = struct.unpack_from(endian + "HH", options, position)
        if code == 0:  # opt_endofopt
            break
        value_start = position + 4
        if code == 9 and length >= 1 and value_start < len(options):
            resolution = options[value_start]
            if resolution & 0x80:
                return 1 << (resolution & 0x7F)
            return 10 ** resolution
        position = (value_start + length + 3) & ~3
    return 1_000_000  # PCAPng default timestamp resolution is microseconds


def iter_pcapng(data: bytes) -> Iterator[Packet]:
    """Yield packets from a PCAPng buffer (SHB/IDB/EPB/SPB blocks).

    Only the blocks needed for flow extraction are interpreted; every other
    block type is skipped using its total length. Timestamps honour each
    Interface Description Block's if_tsresol option.
    """

    if len(data) < 28:
        raise ValueError("PCAPng file is shorter than its Section Header Block")

    offset = 0
    endian = "<"
    interfaces: list[tuple[int, int]] = []

    while offset < len(data):
        if len(data) - offset < 12:
            raise ValueError(f"Truncated PCAPng block header at byte {offset}")

        is_section_header = data[offset:offset + 4] == b"\x0a\x0d\x0d\x0a"
        block_endian = _pcapng_section_endian(data, offset) if is_section_header else endian
        block_type = struct.unpack_from(block_endian + "I", data, offset)[0]
        block_length = struct.unpack_from(block_endian + "I", data, offset + 4)[0]
        if block_length < 12 or offset + block_length > len(data):
            raise ValueError(f"Truncated or invalid PCAPng block at byte {offset}")

        if is_section_header:
            endian = block_endian
            interfaces = []

        # The body excludes the 8-byte block header and the trailing length.
        body = data[offset + 8:offset + block_length - 4]

        if block_type == 0x00000001:  # Interface Description Block
            if len(body) < 8:
                raise ValueError("Truncated PCAPng Interface Description Block")
            linktype, _reserved, _snaplen = struct.unpack_from(endian + "HHI", body, 0)
            units = _pcapng_timestamp_units(body[8:], endian)
            interfaces.append((linktype, units))

        elif block_type == 0x00000006:  # Enhanced Packet Block
            if len(body) < 20:
                raise ValueError("Truncated PCAPng Enhanced Packet Block")
            interface_id, timestamp_high, timestamp_low, captured_length, _original = struct.unpack_from(
                endian + "IIIII", body, 0
            )
            if interface_id >= len(interfaces):
                raise ValueError(f"PCAPng packet references unknown interface {interface_id}")
            linktype, units = interfaces[interface_id]
            if linktype in _PCAPNG_SUPPORTED_LINKTYPES:
                timestamp_units = ((timestamp_high << 32) | timestamp_low) / units
                packet = parse_packet(body[20:20 + captured_length], linktype, timestamp_units)
                if packet is not None:
                    yield packet

        elif block_type == 0x00000003:  # Simple Packet Block (no timestamp)
            if not interfaces:
                raise ValueError("PCAPng Simple Packet Block precedes any Interface Description Block")
            if len(body) < 4:
                raise ValueError("Truncated PCAPng Simple Packet Block")
            original_length = struct.unpack_from(endian + "I", body, 0)[0]
            linktype, _units = interfaces[0]
            if linktype in _PCAPNG_SUPPORTED_LINKTYPES:
                data_length = min(original_length, len(body) - 4)
                packet = parse_packet(body[4:4 + data_length], linktype, 0.0)
                if packet is not None:
                    yield packet

        # All other block types (NRB, ISB, decryption secrets, custom blocks...) are skipped.
        offset += block_length


def iter_pcap_classic(data: bytes) -> Iterator[Packet]:
    """Yield supported packets from a classic micro/nanosecond PCAP buffer."""

    if len(data) < 24:
        raise ValueError("PCAP file is shorter than its global header")
    magic = data[:4]
    formats = {
        b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
        b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
        b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
        b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
    }
    if magic not in formats:
        raise ValueError("Unsupported PCAP magic number")
    endian, timestamp_units = formats[magic]
    _, _, _, _, _, linktype = struct.unpack_from(endian + "HHIIII", data, 4)
    if linktype not in (1, 101, 113):
        raise ValueError(f"Unsupported PCAP link type: {linktype}")
    offset = 24
    while offset < len(data):
        if len(data) - offset < 16:
            raise ValueError(f"Truncated PCAP packet header at byte {offset}")
        seconds, fraction, captured_len, _ = struct.unpack_from(endian + "IIII", data, offset)
        start = offset + 16
        end = start + captured_len
        if end > len(data):
            raise ValueError(f"Truncated PCAP packet data at byte {start}")
        timestamp = seconds + fraction / timestamp_units
        packet = parse_packet(data[start:end], linktype, timestamp)
        if packet is not None:
            yield packet
        offset = end


def iter_pcap(data: bytes) -> Iterator[Packet]:
    """Yield packets from either a classic PCAP or a PCAPng capture buffer."""

    if len(data) >= 4 and data[:4] == b"\x0a\x0d\x0d\x0a":
        yield from iter_pcapng(data)
        return
    yield from iter_pcap_classic(data)


def _mean(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def _std(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    average = _mean(values)
    return math.sqrt(sum((value - average) ** 2 for value in values) / len(values))


def _min(values: list[float]) -> float:
    return min(values) if values else 0.0


def _max(values: list[float]) -> float:
    return max(values) if values else 0.0


def _length_stats(values: list[int]) -> tuple[float, float, float, float]:
    numbers = [float(value) for value in values]
    return _max(numbers), _min(numbers), _mean(numbers), _std(numbers)


@dataclass
class FlowState:
    key: tuple[str, str, int, int, int]
    first_ts: float
    last_ts: float
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    fwd_lengths: list[int] = field(default_factory=list)
    bwd_lengths: list[int] = field(default_factory=list)
    fwd_iat: list[float] = field(default_factory=list)
    bwd_iat: list[float] = field(default_factory=list)
    active_iat: list[float] = field(default_factory=list)
    idle_iat: list[float] = field(default_factory=list)
    fin_flags: int = 0
    syn_flags: int = 0
    rst_flags: int = 0
    psh_flags: int = 0
    fwd_psh_flags: int = 0
    bwd_psh_flags: int = 0
    ack_flags: int = 0
    urg_flags: int = 0
    fwd_urg_flags: int = 0
    bwd_urg_flags: int = 0
    cwe_flags: int = 0
    ece_flags: int = 0
    fwd_window: int = 0
    bwd_window: int = 0
    fwd_data_packets: int = 0
    finished: bool = False

    def add(self, packet: Packet) -> None:
        forward = (packet.src_ip, packet.src_port) == (self.key[0], self.key[2])
        if packet.timestamp > self.last_ts:
            iat = (packet.timestamp - self.last_ts) * 1_000_000.0
            if forward:
                self.fwd_iat.append(iat)
            else:
                self.bwd_iat.append(iat)
            if iat > 1_000_000.0:
                self.idle_iat.append(iat)
            else:
                self.active_iat.append(iat)
        self.last_ts = max(self.last_ts, packet.timestamp)
        if forward:
            self.fwd_packets += 1
            self.fwd_bytes += packet.packet_len
            self.fwd_lengths.append(packet.packet_len)
            if packet.payload_len > 0:
                self.fwd_data_packets += 1
            if packet.window_size and not self.fwd_window:
                self.fwd_window = packet.window_size
            if packet.psh:
                self.fwd_psh_flags += 1
            if packet.urg:
                self.fwd_urg_flags += 1
        else:
            self.bwd_packets += 1
            self.bwd_bytes += packet.packet_len
            self.bwd_lengths.append(packet.packet_len)
            if packet.window_size and not self.bwd_window:
                self.bwd_window = packet.window_size
            if packet.psh:
                self.bwd_psh_flags += 1
            if packet.urg:
                self.bwd_urg_flags += 1
        self.fin_flags += int(packet.fin)
        self.syn_flags += int(packet.syn)
        self.rst_flags += int(packet.rst)
        self.psh_flags += int(packet.psh)
        self.ack_flags += int(packet.ack)
        self.urg_flags += int(packet.urg)
        self.cwe_flags += int(packet.cwe)
        self.ece_flags += int(packet.ece)
        self.finished |= packet.fin or packet.rst

    def record(self) -> dict:
        src_ip, dst_ip, src_port, dst_port, protocol = self.key
        duration_us = max(1.0, (self.last_ts - self.first_ts) * 1_000_000.0)
        duration_s = duration_us / 1_000_000.0
        total_packets = self.fwd_packets + self.bwd_packets
        total_bytes = self.fwd_bytes + self.bwd_bytes
        fwd_max, fwd_min, fwd_mean, fwd_std = _length_stats(self.fwd_lengths)
        bwd_max, bwd_min, bwd_mean, bwd_std = _length_stats(self.bwd_lengths)
        values = [0.0] * FEATURE_COUNT
        values[0] = duration_us
        values[1] = float(self.fwd_packets)
        values[2] = float(self.bwd_packets)
        values[3] = float(self.fwd_bytes)
        values[4] = float(self.bwd_bytes)
        values[5:9] = [fwd_max, fwd_min, fwd_mean, fwd_std]
        values[9:13] = [bwd_max, bwd_min, bwd_mean, bwd_std]
        values[13] = total_bytes / duration_s
        values[14] = total_packets / duration_s
        values[15:19] = [_mean(self.fwd_iat), _std(self.fwd_iat), _max(self.fwd_iat), _min(self.fwd_iat)]
        values[19] = sum(self.fwd_iat)
        values[20] = sum(self.bwd_iat)
        values[21:25] = [_mean(self.bwd_iat), _std(self.bwd_iat), _max(self.bwd_iat), _min(self.bwd_iat)]
        values[25] = float(self.fwd_psh_flags)
        values[26] = float(self.bwd_psh_flags)
        values[27] = float(self.fwd_urg_flags)
        values[28] = float(self.bwd_urg_flags)
        values[29] = float(self.fin_flags)
        values[30] = float(self.syn_flags)
        values[31] = float(self.rst_flags)
        values[32] = float(self.psh_flags)
        values[33] = float(self.ack_flags)
        values[34] = float(self.urg_flags)
        values[35] = float(self.cwe_flags)
        values[36] = float(self.ece_flags)
        values[37] = self.bwd_bytes / self.fwd_bytes if self.fwd_bytes else 0.0
        values[38] = total_bytes / total_packets if total_packets else 0.0
        values[39] = self.fwd_bytes / self.fwd_packets if self.fwd_packets else 0.0
        values[40] = self.bwd_bytes / self.bwd_packets if self.bwd_packets else 0.0
        values[41] = float(self.fwd_window)
        values[42] = float(self.bwd_window)
        values[43] = float(self.fwd_data_packets)
        values[44] = fwd_min
        values[45] = float(self.fwd_packets)
        values[46] = float(self.fwd_bytes)
        values[47] = float(self.bwd_packets)
        values[48] = float(self.bwd_bytes)
        values[49] = _mean(self.active_iat)
        values[50] = _std(self.active_iat)
        values[51] = _max(self.active_iat)
        values[52] = _min(self.active_iat)
        values[53] = _mean(self.idle_iat)
        return {
            "flow_id": f"{_format_endpoint(src_ip, src_port)}-{_format_endpoint(dst_ip, dst_port)}",
            "timestamp": int(self.last_ts * 1000),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": _protocol_name(protocol),
            "features": values,
            "packets": total_packets,
            "bytes": total_bytes,
            "duration": int(duration_us),
        }


class FlowAggregator:
    """Aggregate packets into bidirectional flows and emit stable records."""

    def __init__(self) -> None:
        self._flows: dict[tuple[str, str, int, int, int], FlowState] = {}

    def add(self, packet: Packet) -> None:
        key = _flow_key(packet)
        state = self._flows.get(key)
        if state is None:
            state = FlowState(key=key, first_ts=packet.timestamp, last_ts=packet.timestamp)
            self._flows[key] = state
        state.add(packet)

    def records(self) -> list[dict]:
        return [state.record() for state in sorted(self._flows.values(), key=lambda state: state.last_ts)]

    def drain(self) -> list[dict]:
        records = self.records()
        self._flows.clear()
        return records


def flows_from_pcap(data: bytes) -> list[dict]:
    """Parse a PCAP buffer and return one 54-feature record per flow."""

    aggregator = FlowAggregator()
    for packet in iter_pcap(data):
        aggregator.add(packet)
    return aggregator.drain()
