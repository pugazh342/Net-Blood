use anyhow::{bail, Context, Result};

use crate::config::Config;

/// A borrowed frame delivered to the capture callback.
pub struct Frame<'a> {
    pub data: &'a [u8],
    /// Capture timestamp in microseconds since the Unix epoch, when available.
    pub ts_us: Option<u64>,
    /// Link-layer type (1 Ethernet, 101 raw IP, 113 Linux cooked v1).
    pub linktype: u32,
}

/// An owned frame read from an offline capture file.
pub struct OwnedFrame {
    pub data: Vec<u8>,
    pub ts_us: u64,
    pub linktype: u32,
}

fn rd_u16(bytes: &[u8], offset: usize, little_endian: bool) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(if little_endian { u16::from_le_bytes(raw) } else { u16::from_be_bytes(raw) })
}

fn rd_u32(bytes: &[u8], offset: usize, little_endian: bool) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(if little_endian { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) })
}

/// Read a classic PCAP file (both endians, micro/nanosecond timestamps).
fn read_classic_pcap(bytes: &[u8]) -> Result<Vec<OwnedFrame>> {
    if bytes.len() < 24 {
        bail!("PCAP file is shorter than its global header");
    }
    let little_endian = match &bytes[0..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => false,
        _ => bail!("Unsupported PCAP magic number"),
    };
    let nanoseconds = matches!(&bytes[0..4], [0x4d, 0x3c, 0xb2, 0xa1] | [0xa1, 0xb2, 0x3c, 0x4d]);
    let read_u32 = |offset: usize| -> Result<u32> {
        rd_u32(bytes, offset, little_endian).context("truncated PCAP record")
    };
    let linktype = read_u32(20)?;

    let mut frames = Vec::new();
    let mut offset = 24usize;
    while offset < bytes.len() {
        if bytes.len() - offset < 16 {
            bail!("Truncated PCAP packet header at byte {offset}");
        }
        let ts_seconds = read_u32(offset)? as u64;
        let ts_fraction = read_u32(offset + 4)? as u64;
        let captured_length = read_u32(offset + 8)? as usize;
        let data_start = offset + 16;
        let data_end = data_start.checked_add(captured_length).context("PCAP length overflow")?;
        if data_end > bytes.len() {
            bail!("Truncated PCAP packet data at byte {data_start}");
        }
        let ts_us = if nanoseconds {
            ts_seconds * 1_000_000 + ts_fraction / 1_000
        } else {
            ts_seconds * 1_000_000 + ts_fraction
        };
        frames.push(OwnedFrame { data: bytes[data_start..data_end].to_vec(), ts_us, linktype });
        offset = data_end;
    }
    Ok(frames)
}

/// Decode the PCAPng if_tsresol option (option code 9) into units per second.
fn pcapng_timestamp_units(options: &[u8], little_endian: bool) -> u64 {
    let mut position = 0usize;
    while position + 4 <= options.len() {
        let code = rd_u16(options, position, little_endian).unwrap_or(0);
        let length = rd_u16(options, position + 2, little_endian).unwrap_or(0) as usize;
        if code == 0 {
            break;
        }
        let value_start = position + 4;
        if code == 9 && length >= 1 {
            if let Some(resolution) = options.get(value_start).copied() {
                return if resolution & 0x80 != 0 {
                    1u64.checked_shl((resolution & 0x7f) as u32).unwrap_or(1_000_000)
                } else {
                    10u64.checked_pow(resolution as u32).unwrap_or(1_000_000)
                };
            }
        }
        position = (value_start + length + 3) & !3;
    }
    1_000_000
}

/// Read a PCAPng capture (Section Header / Interface Description / Enhanced and
/// Simple Packet Blocks). Other block types are skipped by their total length.
fn read_pcapng(bytes: &[u8]) -> Result<Vec<OwnedFrame>> {
    if bytes.len() < 28 {
        bail!("PCAPng file is shorter than its Section Header Block");
    }

    struct Interface {
        linktype: u32,
        units_per_second: u64,
    }

    let mut frames = Vec::new();
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut offset = 0usize;
    let mut little_endian = true;

    while offset < bytes.len() {
        if bytes.len() - offset < 12 {
            bail!("Truncated PCAPng block header at byte {offset}");
        }
        let is_section_header = &bytes[offset..offset + 4] == b"\x0a\x0d\x0d\x0a";
        let block_endian = if is_section_header {
            match &bytes[offset + 8..offset + 12] {
                [0x1a, 0x2b, 0x3c, 0x4d] => false,
                [0x4d, 0x3c, 0x2b, 0x1a] => true,
                _ => bail!("Invalid PCAPng Section Header byte-order magic"),
            }
        } else {
            little_endian
        };

        let block_type = rd_u32(bytes, offset, block_endian).context("reading PCAPng block type")?;
        let block_length = rd_u32(bytes, offset + 4, block_endian).context("reading PCAPng block length")? as usize;
        if block_length < 12 || offset + block_length > bytes.len() {
            bail!("Truncated or invalid PCAPng block at byte {offset}");
        }

        if is_section_header {
            little_endian = block_endian;
            interfaces.clear();
        }

        let body_start = offset + 8;
        let body_end = offset + block_length - 4;

        match block_type {
            0x0000_0001 => {
                // Interface Description Block.
                let linktype = rd_u16(bytes, body_start, block_endian).context("reading IDB linktype")? as u32;
                let units = pcapng_timestamp_units(&bytes[body_start + 8..body_end], block_endian);
                interfaces.push(Interface { linktype, units_per_second: units });
            }
            0x0000_0006 => {
                // Enhanced Packet Block.
                let interface_id = rd_u32(bytes, body_start, block_endian).context("reading EPB interface")? as usize;
                let timestamp_high = rd_u32(bytes, body_start + 4, block_endian).context("reading EPB ts high")? as u64;
                let timestamp_low = rd_u32(bytes, body_start + 8, block_endian).context("reading EPB ts low")? as u64;
                let captured_length = rd_u32(bytes, body_start + 12, block_endian).context("reading EPB caplen")? as usize;
                if interface_id >= interfaces.len() {
                    bail!("PCAPng packet references unknown interface {interface_id}");
                }
                let (linktype, units) = {
                    let interface = &interfaces[interface_id];
                    (interface.linktype, interface.units_per_second)
                };
                let timestamp_64 = (timestamp_high << 32) | timestamp_low;
                let ts_us = ((timestamp_64 as u128 * 1_000_000) / units as u128) as u64;
                let data_start = body_start + 20;
                let data_end = (data_start + captured_length).min(body_end);
                frames.push(OwnedFrame {
                    data: bytes[data_start..data_end].to_vec(),
                    ts_us,
                    linktype,
                });
            }
            0x0000_0003 => {
                // Simple Packet Block (no timestamp, uses the first interface).
                if interfaces.is_empty() {
                    bail!("PCAPng Simple Packet Block precedes an Interface Description Block");
                }
                let original_length = rd_u32(bytes, body_start, block_endian).context("reading SPB length")? as usize;
                let data_start = body_start + 4;
                let available = body_end.saturating_sub(data_start);
                let data_length = original_length.min(available);
                let linktype = interfaces[0].linktype;
                frames.push(OwnedFrame {
                    data: bytes[data_start..data_start + data_length].to_vec(),
                    ts_us: 0,
                    linktype,
                });
            }
            _ => {
                // Name Resolution, Interface Statistics, decryption, custom blocks: skip.
            }
        }

        offset += block_length;
    }

    Ok(frames)
}

/// Read a classic PCAP or PCAPng file into owned frames.
pub fn read_pcap(path: &std::path::Path) -> Result<Vec<OwnedFrame>> {
    let bytes = std::fs::read(path).with_context(|| format!("reading PCAP {}", path.display()))?;
    if bytes.len() >= 4 && &bytes[0..4] == b"\x0a\x0d\x0d\x0a" {
        read_pcapng(&bytes)
    } else {
        read_classic_pcap(&bytes)
    }
}

/// Capture live packets through libpcap/Npcap, or replay an offline capture file.
pub fn run(config: &Config, mut on_packet: impl FnMut(Frame<'_>)) -> Result<()> {
    if let Some(path) = &config.offline_file {
        for frame in read_pcap(path)? {
            on_packet(Frame { data: &frame.data, ts_us: Some(frame.ts_us), linktype: frame.linktype });
        }
        return Ok(());
    }

    let mut capture = pcap::Capture::from_device(config.interface.as_str())
        .with_context(|| format!("opening interface {}", config.interface))?
        .promisc(true)
        .snaplen(65_535)
        .timeout(1_000)
        .open()
        .with_context(|| format!("activating interface {}", config.interface))?;
    if let Some(filter) = &config.bpf {
        capture.filter(filter, true).context("applying BPF filter")?;
    }
    let linktype = capture.get_datalink().0 as u32;
    loop {
        match capture.next_packet() {
            Ok(packet) => {
                let ts = {
                    let timeval = packet.header.ts;
                    let seconds = timeval.tv_sec as i64;
                    let microseconds = timeval.tv_usec as i64;
                    Some(seconds.max(0) as u64 * 1_000_000 + microseconds.max(0) as u64)
                };
                on_packet(Frame { data: packet.data, ts_us: ts, linktype });
            }
            // A timeout is normal for a live capture. Other errors are logged and
            // retried so a transient interface event does not kill the engine.
            Err(error) => tracing::warn!(%error, "packet capture read failed; retrying"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_pcap() {
        let path = std::env::temp_dir().join("ai-nids-invalid.pcap");
        std::fs::write(&path, [0u8; 10]).unwrap();
        assert!(read_pcap(&path).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn reads_pcapng_enhanced_packet_timestamp() {
        // One SHB + one IDB (Ethernet, microsecond resolution) + one EPB.
        let frame = vec![0u8; 60];
        let mut data = Vec::new();
        // SHB
        let shb_body = {
            let mut body = Vec::new();
            body.extend_from_slice(&0x1A2B3C4Du32.to_le_bytes());
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&(-1i64).to_le_bytes());
            body
        };
        let shb_total = 12 + shb_body.len();
        data.extend_from_slice(&0x0A0D0D0Au32.to_le_bytes());
        data.extend_from_slice(&(shb_total as u32).to_le_bytes());
        data.extend_from_slice(&shb_body);
        data.extend_from_slice(&(shb_total as u32).to_le_bytes());
        // IDB
        let mut idb_body = Vec::new();
        idb_body.extend_from_slice(&1u16.to_le_bytes());
        idb_body.extend_from_slice(&0u16.to_le_bytes());
        idb_body.extend_from_slice(&65535u32.to_le_bytes());
        // if_tsresol = 6 (microseconds), padded option + end-of-options
        idb_body.extend_from_slice(&9u16.to_le_bytes());
        idb_body.extend_from_slice(&1u16.to_le_bytes());
        idb_body.push(6u8);
        idb_body.extend_from_slice(&[0u8; 3]);
        idb_body.extend_from_slice(&0u16.to_le_bytes());
        idb_body.extend_from_slice(&0u16.to_le_bytes());
        let idb_total = 12 + idb_body.len();
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&(idb_total as u32).to_le_bytes());
        data.extend_from_slice(&idb_body);
        data.extend_from_slice(&(idb_total as u32).to_le_bytes());
        // EPB at timestamp 10 seconds.
        let ts_us: u64 = 10_000_000;
        let mut epb_body = Vec::new();
        epb_body.extend_from_slice(&0u32.to_le_bytes());
        epb_body.extend_from_slice(&((ts_us >> 32) as u32).to_le_bytes());
        epb_body.extend_from_slice(&(ts_us as u32).to_le_bytes());
        epb_body.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        epb_body.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        epb_body.extend_from_slice(&frame);
        while epb_body.len() % 4 != 0 {
            epb_body.push(0);
        }
        let epb_total = 12 + epb_body.len();
        data.extend_from_slice(&6u32.to_le_bytes());
        data.extend_from_slice(&(epb_total as u32).to_le_bytes());
        data.extend_from_slice(&epb_body);
        data.extend_from_slice(&(epb_total as u32).to_le_bytes());

        let path = std::env::temp_dir().join("ai-nids-valid.pcapng");
        std::fs::write(&path, &data).unwrap();
        let frames = read_pcap(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].linktype, 1);
        assert_eq!(frames[0].ts_us, 10_000_000);
    }
}
