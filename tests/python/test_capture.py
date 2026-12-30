import ipaddress
import struct

import pytest

from ai_engine.capture import flows_from_pcap, iter_pcap


def tcp_frame(src: str, dst: str, sport: int, dport: int, flags: int, payload: bytes = b"") -> bytes:
    src_packed = ipaddress.IPv4Address(src).packed
    dst_packed = ipaddress.IPv4Address(dst).packed
    total_len = 20 + 20 + len(payload)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, 6, 0, src_packed, dst_packed
    )
    tcp_header = struct.pack(
        "!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 1024, 0, 0
    )
    return b"\x00" * 12 + b"\x08\x00" + ip_header + tcp_header + payload


def pcap(frames: list[bytes]) -> bytes:
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    records = []
    for index, frame in enumerate(frames):
        seconds = 1_700_000_000 + index // 10
        micros = (index % 10) * 100_000
        records.append(struct.pack("<IIII", seconds, micros, len(frame), len(frame)) + frame)
    return header + b"".join(records)


def test_pcap_replays_bidirectional_flow_with_stable_features():
    forward = tcp_frame("10.0.0.1", "10.0.0.2", 1234, 80, 0x02)
    reverse = tcp_frame("10.0.0.2", "10.0.0.1", 80, 1234, 0x10)
    flows = flows_from_pcap(pcap([forward, reverse]))
    assert len(flows) == 1
    flow = flows[0]
    assert len(flow["features"]) == 54
    assert all(value == value and abs(value) != float("inf") for value in flow["features"])
    assert flow["features"][1] == 1
    assert flow["features"][2] == 1
    assert flow["features"][30] == 1
    assert flow["features"][33] == 1
    assert flow["packets"] == 2
    assert flow["src_ip"] == "10.0.0.1"
    assert flow["dst_ip"] == "10.0.0.2"


def test_directional_psh_flags_are_not_conflated():
    forward = tcp_frame("10.0.0.1", "10.0.0.2", 1234, 80, 0x18, b"request")
    reverse = tcp_frame("10.0.0.2", "10.0.0.1", 80, 1234, 0x10)
    flow = flows_from_pcap(pcap([forward, reverse]))[0]
    assert flow["features"][25] == 1
    assert flow["features"][26] == 0
    assert flow["features"][32] == 1


def test_truncated_pcap_is_rejected():
    with pytest.raises(ValueError, match="Truncated"):
        list(iter_pcap(pcap([tcp_frame("10.0.0.1", "10.0.0.2", 1, 2, 2)])[:-2]))
