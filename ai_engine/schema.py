"""Shared AI-NIDS class and flow-feature contract.

Rust, Python training, Python inference, and API clients must use the same
54-value layout. Keep this module dependency-free so dataset preparation and
packet parsing do not need the ML stack imported.
"""

from __future__ import annotations

import re
import unicodedata


CLASS_NAMES = [
    "Benign",
    "DoS",
    "DDoS",
    "PortScan",
    "BruteForce",
    "WebAttack",
    "Botnet",
    "ZeroDay",
]

FEATURE_COLS = [
    "Flow Duration", "Total Fwd Packets", "Total Bwd Packets", "Total Length of Fwd Packets",
    "Total Length of Bwd Packets", "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
    "Fwd Packet Length Std", "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Bwd Packet Length Std", "Flow Bytes/s", "Flow Packets/s", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max",
    "Fwd IAT Min", "Fwd IAT Total", "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags", "FIN Flag Count", "SYN Flag Count",
    "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count", "CWE Flag Count", "ECE Flag Count",
    "Down/Up Ratio", "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward", "act_data_pkt_fwd", "min_seg_size_forward",
    "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
    "Active Mean", "Active Std", "Active Max", "Active Min", "Idle Mean",
]

FEATURE_COUNT = len(FEATURE_COLS)
assert FEATURE_COUNT == 54

# CICIDS2018 uses several attack-family labels. The normalized aliases also
# accept the eight output names when preparing an already-projected dataset.
ATTACK_MAP = {
    "benign": 0,
    "dos": 1,
    "dos hulk": 1,
    "dos goldeneye": 1,
    "dos slowloris": 1,
    "dos slowhttptest": 1,
    "ddos": 2,
    "portscan": 3,
    "port scan": 3,
    "ftp-patator": 4,
    "ssh-patator": 4,
    "bruteforce": 4,
    "brute force": 4,
    "web attack - brute force": 5,
    "web attack - xss": 5,
    "web attack - sql injection": 5,
    "webattack": 5,
    "bot": 6,
    "botnet": 6,
    "infiltration": 7,
    "zeroday": 7,
}


def normalize_label(value: object) -> str:
    """Normalize case, whitespace, and Unicode dashes in CICIDS label names."""

    text = unicodedata.normalize("NFKC", str(value)).strip().casefold()
    text = re.sub(r"[\u2010-\u2015\u2212]", "-", text)
    return re.sub(r"\s+", " ", text)


def label_to_index(value: object) -> int:
    normalized = normalize_label(value)
    try:
        return ATTACK_MAP[normalized]
    except KeyError as exc:
        raise ValueError(f"Unknown CICIDS2018 label: {value!r}") from exc
