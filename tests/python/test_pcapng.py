"""Minimal PCAPng builder + parser tests (SHB / IDB / EPB)."""

import struct

from ai_engine.capture import flows_from_pcap, iter_pcap

from test_capture import tcp_frame


def _pad4(data: bytes) -> bytes:
    return data + b"\x00" * ((4 - len(data) % 4) % 4)


def _block(block_type: int, body: bytes, endian: str = "<") -> bytes:
    total_length = 12 + len(body)
    return (
        struct.pack(endian + "II", block_type, total_length)
        + body
        + struct.pack(endian + "I", total_length)
    )


def _section_header() -> bytes:
    # Byte-order magic 0x1A2B3C4D packed little-endian, v1.0, section length -1.
    body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    return _block(0x0A0D0D0A, body)


def _interface_description() -> bytes:
    timestamp_option = struct.pack("<HH", 9, 1) + bytes([6]) + b"\x00" * 3  # if_tsresol=us
    end_of_options = struct.pack("<HH", 0, 0)
    body = struct.pack("<HHI", 1, 0, 65535) + timestamp_option + end_of_options
    return _block(0x00000001, body)


def _enhanced_packet(frame: bytes, timestamp_seconds: float) -> bytes:
    timestamp_us = int(timestamp_seconds * 1_000_000)
    high = (timestamp_us >> 32) & 0xFFFFFFFF
    low = timestamp_us & 0xFFFFFFFF
    fixed = struct.pack("<IIIII", 0, high, low, len(frame), len(frame))
    body = fixed + _pad4(frame)
    return _block(0x00000006, body)


def pcapng(packets: list[tuple[bytes, float]]) -> bytes:
    out = _section_header() + _interface_description()
    for frame, timestamp in packets:
        out += _enhanced_packet(frame, timestamp)
    return out


def test_pcapng_enhanced_packets_form_one_flow_with_timing():
    first = tcp_frame("10.0.0.1", "10.0.0.2", 1234, 80, 0x02)
    second = tcp_frame("10.0.0.2", "10.0.0.1", 80, 1234, 0x10)
    data = pcapng([(first, 1_700_000_000.0), (second, 1_700_000_010.0)])

    # The dispatcher recognises PCAPng by its Section Header magic.
    assert data[:4] == b"\x0a\x0d\x0d\x0a"
    assert len(list(iter_pcap(data))) == 2

    flows = flows_from_pcap(data)
    assert len(flows) == 1
    flow = flows[0]
    assert len(flow["features"]) == 54
    assert flow["features"][1] == 1
    assert flow["features"][2] == 1
    # Real interface timestamps (10 s gap), not parse time.
    assert abs(flow["features"][0] - 10_000_000.0) < 1.0
    assert abs(flow["features"][14] - 0.2) < 1e-6


def test_truncated_pcapng_is_rejected():
    data = pcapng([(tcp_frame("10.0.0.1", "10.0.0.2", 1, 2, 0x02), 1_700_000_000.0)])
    import pytest

    with pytest.raises(ValueError, match="PCAPng|Truncated"):
        list(iter_pcap(data[:-8]))
