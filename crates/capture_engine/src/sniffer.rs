use anyhow::{bail, Context, Result};

use crate::config::Config;

/// Read a classic pcap file without requiring a live interface. Both endian
/// variants and micro/nanosecond timestamps are accepted.
pub fn read_pcap(path: &std::path::Path) -> Result<Vec<Vec<u8>>> {
    let bytes = std::fs::read(path).with_context(|| format!("reading PCAP {}", path.display()))?;
    if bytes.len() < 24 {
        bail!("PCAP file is shorter than its global header");
    }
    let little_endian = match &bytes[0..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => false,
        _ => bail!("Unsupported PCAP magic number"),
    };
    let read_u32 = |offset: usize| -> Result<u32> {
        let slice: [u8; 4] = bytes.get(offset..offset + 4).context("truncated PCAP record")?.try_into()?;
        Ok(if little_endian { u32::from_le_bytes(slice) } else { u32::from_be_bytes(slice) })
    };
    let mut packets = Vec::new();
    let mut offset = 24usize;
    while offset < bytes.len() {
        if bytes.len() - offset < 16 {
            bail!("Truncated PCAP packet header at byte {offset}");
        }
        let captured_length = read_u32(offset + 8)? as usize;
        let data_start = offset + 16;
        let data_end = data_start.checked_add(captured_length).context("PCAP length overflow")?;
        if data_end > bytes.len() {
            bail!("Truncated PCAP packet data at byte {data_start}");
        }
        packets.push(bytes[data_start..data_end].to_vec());
        offset = data_end;
    }
    Ok(packets)
}

/// Capture live packets through libpcap/Npcap, or replay an offline PCAP file.
pub fn run(config: &Config, mut on_packet: impl FnMut(&[u8])) -> Result<()> {
    if let Some(path) = &config.offline_file {
        for packet in read_pcap(path)? {
            on_packet(&packet);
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
    loop {
        match capture.next_packet() {
            Ok(packet) => on_packet(packet.data),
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
}
