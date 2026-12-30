export const attackColors = {
  Benign: '#4ade80',
  DoS: '#fb7185',
  DDoS: '#f43f5e',
  PortScan: '#fbbf24',
  BruteForce: '#fb923c',
  WebAttack: '#a78bfa',
  Botnet: '#60a5fa',
  ZeroDay: '#e879f9',
};

const now = Date.now();

export const fallbackStats = {
  timestamp: now,
  uptime_seconds: 3672,
  total_flows: 125430,
  benign_flows: 120015,
  attack_flows: 5415,
  threat_score: 42,
  packets_per_second: 15230,
  bytes_per_second: 18340200,
  active_alerts: 7,
  capture_status: 'active',
  capture_mode: 'demo',
  data_source: 'synthetic-demo',
  model_source: 'demo-synthetic',
  attack_breakdown: { Benign: 120015, DoS: 1200, DDoS: 800, PortScan: 2100, BruteForce: 315, WebAttack: 500, Botnet: 400, ZeroDay: 100 },
  chart_data: Array.from({ length: 60 }, (_, index) => 12000 + Math.sin(index / 4) * 2200 + index * 45),
};

const alertSeeds = [
  ['DDoS', 'CRITICAL', '185.220.101.42', '10.0.0.14', 443, 'DDoS_VOLUME', 0.984, 12],
  ['PortScan', 'HIGH', '45.148.10.87', '10.0.0.14', 22, 'PORT_SCAN', 0.972, 38],
  ['DoS', 'CRITICAL', '103.75.190.28', '10.0.0.14', 80, 'SYN_FLOOD', 0.991, 65],
  ['WebAttack', 'HIGH', '91.240.118.172', '10.0.0.14', 443, 'DATA_EXFILTRATION', 0.842, 180],
  ['BruteForce', 'HIGH', '194.26.135.41', '10.0.0.14', 22, 'BRUTE_FORCE', 0.913, 300],
  ['Botnet', 'MEDIUM', '203.0.113.77', '10.0.0.14', 53, 'BOTNET_BEACON', 0.765, 480],
  ['ZeroDay', 'CRITICAL', '198.51.100.24', '10.0.0.14', 443, 'AUTOENCODER_ANOMALY', 0.941, 660],
  ['DoS', 'MEDIUM', '192.168.1.24', '10.0.0.18', 80, 'SLOW_DOS', 0.612, 900],
];

export const fallbackAlerts = alertSeeds.map((item, index) => ({
  id: index + 1,
  timestamp: now - item[7] * 1000,
  flow_id: index + 1,
  attack_type: item[0],
  severity: item[1],
  src_ip: item[2],
  dst_ip: item[3],
  dst_port: item[4],
  src_port: 43000 + index,
  rule_name: item[5],
  confidence: item[6],
  description: `${item[5].replaceAll('_', ' ')} detected on TCP/${item[4]}.`,
  acknowledged: index === 7,
}));

const flowLabels = ['DDoS', 'PortScan', 'DoS', 'WebAttack', 'BruteForce', 'Botnet', 'ZeroDay', 'Benign', 'Benign', 'Benign'];
export const fallbackFlows = flowLabels.map((label, index) => ({
  id: index + 1,
  timestamp: now - index * 47000,
  src_ip: alertSeeds[index]?.[2] || `192.168.1.${20 + index}`,
  dst_ip: index < 7 ? '10.0.0.14' : '10.0.0.18',
  src_port: 43000 + index,
  dst_port: [443, 22, 80, 443, 22, 53, 443, 443, 53, 80][index],
  protocol: index === 5 ? 'UDP' : 'TCP',
  label,
  attack_type: label,
  confidence: index < 7 ? alertSeeds[index][6] : 0.998,
  severity: index < 7 ? alertSeeds[index][1] : 'LOW',
  packets: 1200 + index * 340,
  bytes: 18000 + index * 25000,
  duration: 1000000 + index * 20000,
}));

export const fallbackInterfaces = [
  { name: 'eth0', status: 'up', type: 'Ethernet', speed: '1 Gbps' },
  { name: 'wlan0', status: 'up', type: 'Wireless', speed: '802.11ac' },
];
