use std::time::{Duration, Instant};

use dashmap::DashMap;
use nids_core::{FlowFeatures, FlowKey, FlowRecord};

use crate::parser::ParsedPacket;

#[derive(Debug)]
pub struct FlowEntry {
    key: FlowKey,
    first_seen: Instant,
    last_seen: Instant,
    // Capture-time timestamps (microseconds since epoch). These drive duration
    // and inter-arrival features so offline PCAP replay keeps the original timing
    // instead of measuring how fast the file was parsed.
    first_capture_us: Option<u64>,
    last_capture_us: Option<u64>,
    fwd_packets: u64,
    bwd_packets: u64,
    fwd_bytes: u64,
    bwd_bytes: u64,
    fwd_lengths: Vec<u32>,
    bwd_lengths: Vec<u32>,
    fwd_iat: Vec<f64>,
    bwd_iat: Vec<f64>,
    active_iat: Vec<f64>,
    idle_iat: Vec<f64>,
    last_packet: Option<Instant>,
    fin_flags: u64,
    syn_flags: u64,
    rst_flags: u64,
    psh_flags: u64,
    fwd_psh_flags: u64,
    bwd_psh_flags: u64,
    ack_flags: u64,
    urg_flags: u64,
    fwd_urg_flags: u64,
    bwd_urg_flags: u64,
    cwe_flags: u64,
    ece_flags: u64,
    fwd_window: u16,
    bwd_window: u16,
    fwd_data_packets: u64,
    finished: bool,
}

impl FlowEntry {
    fn new(key: FlowKey, packet: &ParsedPacket, capture_ts_us: Option<u64>) -> Self {
        let now = Instant::now();
        Self {
            key,
            first_seen: now,
            last_seen: now,
            first_capture_us: None,
            last_capture_us: None,
            fwd_packets: 0,
            bwd_packets: 0,
            fwd_bytes: 0,
            bwd_bytes: 0,
            fwd_lengths: Vec::new(),
            bwd_lengths: Vec::new(),
            fwd_iat: Vec::new(),
            bwd_iat: Vec::new(),
            active_iat: Vec::new(),
            idle_iat: Vec::new(),
            last_packet: None,
            fin_flags: 0,
            syn_flags: 0,
            rst_flags: 0,
            psh_flags: 0,
            fwd_psh_flags: 0,
            bwd_psh_flags: 0,
            ack_flags: 0,
            urg_flags: 0,
            fwd_urg_flags: 0,
            bwd_urg_flags: 0,
            cwe_flags: 0,
            ece_flags: 0,
            fwd_window: 0,
            bwd_window: 0,
            fwd_data_packets: 0,
            finished: false,
        }
        .with_packet(packet, capture_ts_us)
    }

    fn with_packet(mut self, packet: &ParsedPacket, capture_ts_us: Option<u64>) -> Self {
        self.update(packet, capture_ts_us);
        self
    }

    fn update(&mut self, packet: &ParsedPacket, capture_ts_us: Option<u64>) {
        let now = Instant::now();
        let forward = packet.src_ip == self.key.src_ip && packet.src_port == self.key.src_port;

        // Inter-arrival time prefers the capture timestamp (correct for offline
        // replay) and falls back to wall-clock time for live packets without one.
        let iat_us: Option<f64> = match (capture_ts_us, self.last_capture_us) {
            (Some(ts), Some(previous)) if ts > previous => Some((ts - previous) as f64),
            _ => self.last_packet.map(|previous| now.duration_since(previous).as_secs_f64() * 1_000_000.0),
        };
        if let Some(iat) = iat_us {
            if forward {
                self.fwd_iat.push(iat);
            } else {
                self.bwd_iat.push(iat);
            }
            if iat > 1_000_000.0 {
                self.idle_iat.push(iat);
            } else {
                self.active_iat.push(iat);
            }
        }

        if let Some(ts) = capture_ts_us {
            if self.first_capture_us.is_none() {
                self.first_capture_us = Some(ts);
            }
            self.last_capture_us = Some(self.last_capture_us.map_or(ts, |previous| previous.max(ts)));
        }
        self.last_packet = Some(now);
        self.last_seen = now;

        if forward {
            self.fwd_packets += 1;
            self.fwd_bytes += packet.packet_len as u64;
            self.fwd_lengths.push(packet.packet_len as u32);
            if packet.payload_len > 0 {
                self.fwd_data_packets += 1;
            }
            if packet.window_size > 0 && self.fwd_window == 0 {
                self.fwd_window = packet.window_size;
            }
            if packet.tcp_flags.psh {
                self.fwd_psh_flags += 1;
            }
            if packet.tcp_flags.urg {
                self.fwd_urg_flags += 1;
            }
        } else {
            self.bwd_packets += 1;
            self.bwd_bytes += packet.packet_len as u64;
            self.bwd_lengths.push(packet.packet_len as u32);
            if packet.window_size > 0 && self.bwd_window == 0 {
                self.bwd_window = packet.window_size;
            }
            if packet.tcp_flags.psh {
                self.bwd_psh_flags += 1;
            }
            if packet.tcp_flags.urg {
                self.bwd_urg_flags += 1;
            }
        }

        self.fin_flags += packet.tcp_flags.fin as u64;
        self.syn_flags += packet.tcp_flags.syn as u64;
        self.rst_flags += packet.tcp_flags.rst as u64;
        self.psh_flags += packet.tcp_flags.psh as u64;
        self.ack_flags += packet.tcp_flags.ack as u64;
        self.urg_flags += packet.tcp_flags.urg as u64;
        self.cwe_flags += packet.tcp_flags.cwe as u64;
        self.ece_flags += packet.tcp_flags.ece as u64;
        self.finished |= packet.tcp_flags.fin || packet.tcp_flags.rst;
    }

    fn is_finished(&self) -> bool {
        self.finished
    }

    fn record(&self) -> FlowRecord {
        let mut values = [0.0; 54];
        // Duration comes from capture timestamps when available; otherwise from
        // the engine's wall-clock lifetime. Never zero (rates divide by it).
        let duration_micros = match (self.first_capture_us, self.last_capture_us) {
            (Some(first), Some(last)) if last >= first => ((last - first) as f64).max(1.0),
            _ => self.first_seen.elapsed().as_micros().max(1) as f64,
        };
        let duration_seconds = (duration_micros / 1_000_000.0).max(0.000001);
        let total_packets = self.fwd_packets + self.bwd_packets;
        let total_bytes = self.fwd_bytes + self.bwd_bytes;
        values[0] = duration_micros;
        values[1] = self.fwd_packets as f64;
        values[2] = self.bwd_packets as f64;
        values[3] = self.fwd_bytes as f64;
        values[4] = self.bwd_bytes as f64;
        let (fwd_max, fwd_min, fwd_mean, fwd_std) = length_stats(&self.fwd_lengths);
        let (bwd_max, bwd_min, bwd_mean, bwd_std) = length_stats(&self.bwd_lengths);
        values[5] = fwd_max;
        values[6] = fwd_min;
        values[7] = fwd_mean;
        values[8] = fwd_std;
        values[9] = bwd_max;
        values[10] = bwd_min;
        values[11] = bwd_mean;
        values[12] = bwd_std;
        values[13] = total_bytes as f64 / duration_seconds;
        values[14] = total_packets as f64 / duration_seconds;
        values[15] = mean(&self.fwd_iat);
        values[16] = std_dev(&self.fwd_iat);
        values[17] = self.fwd_iat.iter().copied().fold(0.0, f64::max);
        values[18] = self.fwd_iat.iter().copied().fold(f64::INFINITY, f64::min);
        if values[18].is_infinite() {
            values[18] = 0.0;
        }
        values[19] = self.fwd_iat.iter().sum();
        values[20] = self.bwd_iat.iter().sum();
        values[21] = mean(&self.bwd_iat);
        values[22] = std_dev(&self.bwd_iat);
        values[23] = self.bwd_iat.iter().copied().fold(0.0, f64::max);
        values[24] = self.bwd_iat.iter().copied().fold(f64::INFINITY, f64::min);
        if values[24].is_infinite() {
            values[24] = 0.0;
        }
        values[25] = self.fwd_psh_flags as f64;
        values[26] = self.bwd_psh_flags as f64;
        values[27] = self.fwd_urg_flags as f64;
        values[28] = self.bwd_urg_flags as f64;
        values[29] = self.fin_flags as f64;
        values[30] = self.syn_flags as f64;
        values[31] = self.rst_flags as f64;
        values[32] = self.psh_flags as f64;
        values[33] = self.ack_flags as f64;
        values[34] = self.urg_flags as f64;
        values[35] = self.cwe_flags as f64;
        values[36] = self.ece_flags as f64;
        values[37] = if self.fwd_bytes == 0 { 0.0 } else { self.bwd_bytes as f64 / self.fwd_bytes as f64 };
        values[38] = if total_packets == 0 { 0.0 } else { total_bytes as f64 / total_packets as f64 };
        values[39] = if self.fwd_packets == 0 { 0.0 } else { self.fwd_bytes as f64 / self.fwd_packets as f64 };
        values[40] = if self.bwd_packets == 0 { 0.0 } else { self.bwd_bytes as f64 / self.bwd_packets as f64 };
        values[41] = self.fwd_window as f64;
        values[42] = self.bwd_window as f64;
        values[43] = self.fwd_data_packets as f64;
        values[44] = fwd_min;
        values[45] = self.fwd_packets as f64;
        values[46] = self.fwd_bytes as f64;
        values[47] = self.bwd_packets as f64;
        values[48] = self.bwd_bytes as f64;
        values[49] = mean(&self.active_iat);
        values[50] = std_dev(&self.active_iat);
        values[51] = self.active_iat.iter().copied().fold(0.0, f64::max);
        values[52] = self.active_iat.iter().copied().fold(f64::INFINITY, f64::min);
        if values[52].is_infinite() {
            values[52] = 0.0;
        }
        values[53] = mean(&self.idle_iat);
        FlowRecord::from_key(&self.key, FlowFeatures::from_values(values), now_millis())
    }
}

fn now_millis() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

fn mean(values: &[f64]) -> f64 {
    if values.is_empty() {
        0.0
    } else {
        values.iter().sum::<f64>() / values.len() as f64
    }
}

fn std_dev(values: &[f64]) -> f64 {
    if values.len() < 2 {
        return 0.0;
    }
    let average = mean(values);
    (values.iter().map(|value| (value - average).powi(2)).sum::<f64>() / values.len() as f64).sqrt()
}

fn length_stats(values: &[u32]) -> (f64, f64, f64, f64) {
    if values.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }
    let as_f64: Vec<f64> = values.iter().map(|value| *value as f64).collect();
    let max = as_f64.iter().copied().fold(0.0, f64::max);
    let min = as_f64.iter().copied().fold(f64::INFINITY, f64::min);
    let mean = mean(&as_f64);
    (max, min, mean, std_dev(&as_f64))
}

pub struct FlowTable {
    entries: DashMap<FlowKey, FlowEntry>,
    max_entries: usize,
}

impl FlowTable {
    pub fn new(capacity: usize) -> Self {
        Self { entries: DashMap::with_capacity(capacity), max_entries: capacity.max(1) }
    }

    /// Insert/update a packet. Returns an evicted flow record when the table is
    /// at capacity and a new flow forces one out (load shedding); normal updates
    /// return None and flows are emitted by the timeout/drain paths.
    pub fn update(&self, packet: &ParsedPacket, capture_ts_us: Option<u64>) -> Option<FlowRecord> {
        let key = packet.flow_key();

        // Select a victim in a short-lived scope so the iterator's shared borrow
        // is released before the mutable removal below.
        let needs_eviction = !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries;
        let evicted: Option<FlowRecord> = if needs_eviction {
            let victim_key = self.entries.iter().next().map(|entry| entry.key().clone());
            match victim_key {
                Some(victim_key) => self.entries.remove(&victim_key).map(|(_, old_entry)| old_entry.record()),
                None => None,
            }
        } else {
            None
        };

        {
            let mut is_new = false;
            let mut entry = self.entries.entry(key.clone()).or_insert_with(|| {
                is_new = true;
                FlowEntry::new(key.clone(), packet, capture_ts_us)
            });
            // The vacant entry already consumed its first packet. Existing entries
            // consume this packet exactly once.
            if !is_new {
                entry.update(packet, capture_ts_us);
            }
        }
        evicted
    }

    /// Flush flows idle longer than `idle_timeout`, or alive longer than
    /// `max_age` (active-timeout segmentation so ongoing attacks are emitted
    /// periodically rather than only after they stop).
    pub fn collect_timed_out(&self, idle_timeout: Duration, max_age: Duration) -> Vec<FlowRecord> {
        let expired: Vec<FlowKey> = self
            .entries
            .iter()
            .filter(|entry| {
                let idle_limit = if entry.value().is_finished() {
                    Duration::from_millis(500)
                } else {
                    idle_timeout
                };
                let idle_expired = entry.value().last_seen.elapsed() > idle_limit;
                let active_expired = entry.value().first_seen.elapsed() > max_age;
                idle_expired || active_expired
            })
            .map(|entry| entry.key().clone())
            .collect();
        expired
            .into_iter()
            .filter_map(|key| self.entries.remove(&key).map(|(_, entry)| entry.record()))
            .collect()
    }

    /// Flush all remaining flows when an offline capture reaches end-of-file.
    pub fn drain(&self) -> Vec<FlowRecord> {
        let keys: Vec<FlowKey> = self.entries.iter().map(|entry| entry.key().clone()).collect();
        keys.into_iter().filter_map(|key| self.entries.remove(&key).map(|(_, entry)| entry.record())).collect()
    }

    pub fn active_count(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::TcpFlags;

    fn packet(src: [u8; 4], dst: [u8; 4], source: u16, destination: u16, syn: bool) -> ParsedPacket {
        ParsedPacket {
            src_ip: src,
            dst_ip: dst,
            src_port: source,
            dst_port: destination,
            protocol: 6,
            payload_len: 20,
            packet_len: 60,
            window_size: 1024,
            tcp_flags: TcpFlags { syn, ack: !syn, ..TcpFlags::default() },
        }
    }

    #[test]
    fn aggregates_reverse_packets_into_one_flow() {
        let table = FlowTable::new(10);
        let forward = packet([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80, true);
        let reverse = packet([10, 0, 0, 2], [10, 0, 0, 1], 80, 1234, false);
        assert!(table.update(&forward, None).is_none());
        assert!(table.update(&reverse, None).is_none());
        assert_eq!(table.active_count(), 1);
        let records = table.drain();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].features.get(1), 1.0);
        assert_eq!(records[0].features.get(2), 1.0);
        assert_eq!(table.active_count(), 0);
    }

    #[test]
    fn capture_timestamps_drive_duration_and_rate() {
        let table = FlowTable::new(10);
        let first = packet([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80, true);
        let second = packet([10, 0, 0, 2], [10, 0, 0, 1], 80, 1234, false);
        table.update(&first, Some(1_000_000));
        table.update(&second, Some(11_000_000)); // 10 seconds later
        let record = table.drain().pop().expect("one flow");
        assert!((record.features.get(0) - 10_000_000.0).abs() < 1.0);
        assert!((record.features.get(14) - 0.2).abs() < 1e-6);
    }

    #[test]
    fn table_evicts_at_capacity_and_returns_record() {
        let table = FlowTable::new(2);
        let first = packet([10, 0, 0, 1], [10, 0, 0, 2], 1001, 80, true);
        let second = packet([10, 0, 0, 1], [10, 0, 0, 2], 1002, 80, true);
        let third = packet([10, 0, 0, 1], [10, 0, 0, 2], 1003, 80, true);
        assert!(table.update(&first, None).is_none());
        assert!(table.update(&second, None).is_none());
        let evicted = table.update(&third, None);
        assert!(evicted.is_some());
        assert!(table.active_count() <= 2);
    }
}
