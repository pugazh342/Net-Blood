//! Bounds-checked IPv4 / Ethernet + TCP/UDP/ICMP header metadata extraction.
//!
//! Only the bytes needed for rolling verdict decisions are read; payloads are
//! never copied. Malformed, fragmented (non-initial), or unsupported packets
//! return `None` so the caller can apply its fail-open / fail-closed policy.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkType {
    Ethernet,
    RawIp,
}

/// Minimal L3/L4 metadata for inline verdicts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketMeta {
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    /// IANA protocol number: 6 = TCP, 17 = UDP, 1 = ICMP.
    pub protocol: u8,
    /// TCP flags byte (FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20).
    pub tcp_flags: u8,
    /// Total IP packet length in bytes (clamped to slice length).
    pub length: usize,
    pub ts_ms: u64,
}

impl PacketMeta {
    pub fn is_syn(&self) -> bool {
        self.protocol == 6 && self.tcp_flags & 0x02 != 0 && self.tcp_flags & 0x10 == 0
    }

    pub fn is_rst(&self) -> bool {
        self.protocol == 6 && self.tcp_flags & 0x04 != 0
    }

    pub fn is_ack(&self) -> bool {
        self.protocol == 6 && self.tcp_flags & 0x10 != 0
    }
}

/// Parse an Ethernet II frame (14-byte header, IPv4 only for the fast path).
pub fn parse_ethernet(frame: &[u8], ts_ms: u64) -> Option<PacketMeta> {
    if frame.len() < 14 {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    match ethertype {
        0x0800 => parse_ipv4(&frame[14..], ts_ms),
        // 802.1Q VLAN tag: skip the 4-byte tag and read the inner ethertype.
        0x8100 | 0x88a8 => {
            if frame.len() < 18 {
                return None;
            }
            let inner = u16::from_be_bytes([frame[16], frame[17]]);
            if inner == 0x0800 {
                parse_ipv4(&frame[18..], ts_ms)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Parse a raw IPv4 packet (with optional TCP, UDP or ICMP header).
pub fn parse_ipv4(packet: &[u8], ts_ms: u64) -> Option<PacketMeta> {
    if packet.len() < 20 {
        return None;
    }
    let version_ihl = packet[0];
    if version_ihl >> 4 != 4 {
        return None;
    }
    let ihl = (version_ihl & 0x0f) as usize * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl {
        return None;
    }
    let length = total_len.min(packet.len());

    // Fragments other than the first cannot be safely attributed to a flow.
    let frag_field = u16::from_be_bytes([packet[6], packet[7]]);
    if frag_field & 0x3fff != 0 {
        return None;
    }

    let protocol = packet[9];
    let src_ip = format!("{}.{}.{}.{}", packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = format!("{}.{}.{}.{}", packet[16], packet[17], packet[18], packet[19]);
    let payload = &packet[ihl..length];

    let (src_port, dst_port, tcp_flags) = match protocol {
        6 => {
            // TCP: 20-byte minimum header, data offset in the upper nibble of byte 12.
            if payload.len() < 20 {
                return None;
            }
            let data_offset = (payload[12] >> 4) as usize * 4;
            if data_offset < 20 || payload.len() < data_offset {
                return None;
            }
            (
                u16::from_be_bytes([payload[0], payload[1]]),
                u16::from_be_bytes([payload[2], payload[3]]),
                payload[13],
            )
        }
        17 => {
            if payload.len() < 8 {
                return None;
            }
            (
                u16::from_be_bytes([payload[0], payload[1]]),
                u16::from_be_bytes([payload[2], payload[3]]),
                0,
            )
        }
        1 => (0, 0, 0),
        _ => (0, 0, 0),
    };

    Some(PacketMeta {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        tcp_flags,
        length,
        ts_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn syn_packet() -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45; // IPv4, IHL 5
        p[2] = 0; p[3] = 40; // total length
        p[8] = 64; // TTL
        p[9] = 6; // TCP
        p[12..16].copy_from_slice(&[203, 0, 113, 7]);
        p[16..20].copy_from_slice(&[10, 0, 0, 14]);
        p[20..22].copy_from_slice(&43000u16.to_be_bytes());
        p[22..24].copy_from_slice(&[0, 80]);
        p[32] = 0x50; // TCP data offset 5
        p[33] = 0x02; // SYN
        p
    }

    #[test]
    fn parses_ipv4_tcp_syn() {
        let meta = parse_ipv4(&syn_packet(), 1_000).unwrap();
        assert_eq!(meta.src_ip, "203.0.113.7");
        assert_eq!(meta.dst_ip, "10.0.0.14");
        assert_eq!(meta.src_port, 43000);
        assert_eq!(meta.dst_port, 80);
        assert!(meta.is_syn());
        assert!(!meta.is_ack());
        assert_eq!(meta.length, 40);
    }

    #[test]
    fn parses_ethernet_and_vlan_frames() {
        let ip = syn_packet();
        let mut frame = vec![0u8; 14];
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame.extend_from_slice(&ip);
        assert_eq!(parse_ethernet(&frame, 5).unwrap().src_ip, "203.0.113.7");

        let mut vlan = vec![0u8; 18];
        vlan[12..14].copy_from_slice(&[0x81, 0x00]);
        vlan[16..18].copy_from_slice(&[0x08, 0x00]);
        vlan.extend_from_slice(&ip);
        assert_eq!(parse_ethernet(&vlan, 6).unwrap().src_ip, "203.0.113.7");
    }

    #[test]
    fn rejects_malformed_and_fragmented_packets() {
        assert!(parse_ipv4(&[], 1).is_none());
        assert!(parse_ipv4(&[0u8; 10], 1).is_none());
        let mut ipv6 = syn_packet();
        ipv6[0] = 0x60;
        assert!(parse_ipv4(&ipv6, 1).is_none());
        let mut fragment = syn_packet();
        fragment[6..8].copy_from_slice(&[0x00, 0x01]); // non-zero fragment offset
        assert!(parse_ipv4(&fragment, 1).is_none());
        assert!(parse_ethernet(&[0u8; 12], 1).is_none());
    }
}
