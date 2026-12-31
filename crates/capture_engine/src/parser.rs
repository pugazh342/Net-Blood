use nids_core::FlowKey;

#[derive(Debug, Clone, Copy, Default)]
pub struct TcpFlags {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
    pub urg: bool,
    pub ece: bool,
    pub cwe: bool,
}

#[derive(Debug, Clone)]
pub struct ParsedPacket {
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub payload_len: usize,
    pub packet_len: usize,
    pub window_size: u16,
    pub tcp_flags: TcpFlags,
}

impl ParsedPacket {
    pub fn flow_key(&self) -> FlowKey {
        FlowKey::new(self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol)
    }
}

fn be_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*data.get(offset)?, *data.get(offset + 1)?]))
}

/// Parse Ethernet (linktype 1), raw IPv4 (101), or Linux cooked v1 (113) frames.
/// IPv6 and malformed/truncated packets are safely ignored.
pub fn parse_packet(data: &[u8], linktype: u32) -> Option<ParsedPacket> {
    let (network_offset, _ether_type) = match linktype {
        1 => {
            // Ethernet + one or more 802.1Q VLAN tags.
            if data.len() < 14 {
                return None;
            }
            let mut network_offset = 14usize;
            let mut ether_type = be_u16(data, 12)?;
            while ether_type == 0x8100 || ether_type == 0x88a8 {
                if data.len() < network_offset + 4 {
                    return None;
                }
                ether_type = be_u16(data, network_offset + 2)?;
                network_offset += 4;
            }
            if ether_type != 0x0800 {
                return None;
            }
            (network_offset, ether_type)
        }
        101 => {
            // Raw IP: the version nibble selects the family; only IPv4 is decoded.
            if data.is_empty() || data[0] >> 4 != 4 {
                return None;
            }
            (0usize, 0x0800u16)
        }
        113 => {
            // Linux cooked capture v1: 16-byte pseudo-header, ethertype at offset 14.
            if data.len() < 16 {
                return None;
            }
            let ether_type = be_u16(data, 14)?;
            if ether_type != 0x0800 {
                return None;
            }
            (16usize, ether_type)
        }
        _ => return None,
    };

    let ip_start = network_offset;
    let version_ihl = *data.get(ip_start)?;
    if version_ihl >> 4 != 4 {
        return None;
    }
    let ip_header_len = ((version_ihl & 0x0f) as usize) * 4;
    if ip_header_len < 20 || data.len() < ip_start + ip_header_len {
        return None;
    }
    let total_length = be_u16(data, ip_start + 2)? as usize;
    let ip_end = (ip_start + total_length).min(data.len());
    if total_length < ip_header_len || ip_end <= ip_start + ip_header_len {
        return None;
    }
    let protocol = data[ip_start + 9];
    let mut src_ip = [0u8; 4];
    let mut dst_ip = [0u8; 4];
    src_ip.copy_from_slice(&data[ip_start + 12..ip_start + 16]);
    dst_ip.copy_from_slice(&data[ip_start + 16..ip_start + 20]);
    let transport = ip_start + ip_header_len;

    let (src_port, dst_port, payload_len, _header_len, window_size, tcp_flags) = match protocol {
        6 => {
            if ip_end < transport + 20 {
                return None;
            }
            let source = be_u16(data, transport)?;
            let destination = be_u16(data, transport + 2)?;
            let tcp_header_len = ((data[transport + 12] >> 4) as usize) * 4;
            if tcp_header_len < 20 || ip_end < transport + tcp_header_len {
                return None;
            }
            let flags = TcpFlags {
                fin: data[transport + 13] & 0x01 != 0,
                syn: data[transport + 13] & 0x02 != 0,
                rst: data[transport + 13] & 0x04 != 0,
                psh: data[transport + 13] & 0x08 != 0,
                ack: data[transport + 13] & 0x10 != 0,
                urg: data[transport + 13] & 0x20 != 0,
                ece: data[transport + 13] & 0x40 != 0,
                cwe: data[transport + 13] & 0x80 != 0,
            };
            (source, destination, ip_end - transport - tcp_header_len, tcp_header_len, be_u16(data, transport + 14)?, flags)
        }
        17 => {
            if ip_end < transport + 8 {
                return None;
            }
            let source = be_u16(data, transport)?;
            let destination = be_u16(data, transport + 2)?;
            let udp_length = be_u16(data, transport + 4)? as usize;
            let payload = udp_length.saturating_sub(8).min(ip_end - transport - 8);
            (source, destination, payload, 8, 0, TcpFlags::default())
        }
        1 => {
            if ip_end < transport + 8 {
                return None;
            }
            (0, 0, ip_end - transport - 8, 8, 0, TcpFlags::default())
        }
        _ => return None,
    };

    Some(ParsedPacket {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        payload_len,
        packet_len: ip_end - ip_start,
        window_size,
        tcp_flags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_short_packets() {
        assert!(parse_packet(&[], 1).is_none());
        assert!(parse_packet(&[0; 13], 1).is_none());
    }

    #[test]
    fn ignores_non_ipv4_traffic() {
        let mut packet = vec![0u8; 14];
        packet[12] = 0x86;
        packet[13] = 0xdd;
        assert!(parse_packet(&packet, 1).is_none());
    }

    #[test]
    fn rejects_unsupported_linktype() {
        assert!(parse_packet(&[0u8; 40], 999).is_none());
    }
}
