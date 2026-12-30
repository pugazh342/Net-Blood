"""Prepare a raw CICIDS2018 CSV for the AI-NIDS 54-feature trainer.

The published dataset uses a few different optional names and does not include
the four subflow columns used by the shared feature contract. This script adds
those derived columns and writes a clean CSV without modifying the source file.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd

from .schema import FEATURE_COLS


ALIASES = {
    "Flow Duration": ["Flow Duration", "Flow Duration (microseconds)"],
    "Average Packet Size": ["Average Packet Size", "Mean Packet Length"],
    "Down/Up Ratio": ["Down/Up Ratio", "Down Up Ratio"],
    "Init_Win_bytes_forward": ["Init_Win_bytes_forward", "Init Win Bytes Forward"],
    "Init_Win_bytes_backward": ["Init_Win_bytes_backward", "Init Win Bytes Backward"],
}

DERIVED_SOURCES = {
    "Subflow Fwd Packets": "Total Fwd Packets",
    "Subflow Fwd Bytes": "Total Length of Fwd Packets",
    "Subflow Bwd Packets": "Total Bwd Packets",
    "Subflow Bwd Bytes": "Total Length of Bwd Packets",
}


def prepare(frame: pd.DataFrame) -> pd.DataFrame:
    frame = frame.copy()
    frame.columns = frame.columns.str.strip()
    if "Label" not in frame.columns:
        raise ValueError("Dataset must contain a Label column")

    for canonical, aliases in ALIASES.items():
        if canonical not in frame.columns:
            for alias in aliases:
                if alias in frame.columns:
                    frame[canonical] = frame[alias]
                    break

    for derived, source in DERIVED_SOURCES.items():
        if derived not in frame.columns:
            if source not in frame.columns:
                raise ValueError(f"Cannot derive {derived}: missing {source}")
            frame[derived] = frame[source]

    if "Average Packet Size" not in frame.columns:
        packets = frame["Total Fwd Packets"] + frame["Total Bwd Packets"]
        lengths = frame["Total Length of Fwd Packets"] + frame["Total Length of Bwd Packets"]
        frame["Average Packet Size"] = lengths / packets.replace(0, np.nan)
    if "Down/Up Ratio" not in frame.columns:
        forward = frame["Total Length of Fwd Packets"].replace(0, np.nan)
        frame["Down/Up Ratio"] = frame["Total Length of Bwd Packets"] / forward

    missing = [column for column in FEATURE_COLS if column not in frame.columns]
    if missing:
        raise ValueError(f"Dataset is missing required columns: {missing}")

    features = frame[FEATURE_COLS].apply(pd.to_numeric, errors="coerce")
    features = features.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    features["Label"] = frame["Label"].astype(str).str.strip()
    return features


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="Raw CICIDS2018 CSV")
    parser.add_argument("--output", required=True, help="Prepared CSV path")
    args = parser.parse_args()
    source = Path(args.input)
    destination = Path(args.output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    prepared = prepare(pd.read_csv(source, low_memory=False))
    prepared.to_csv(destination, index=False)
    print(f"Wrote {len(prepared):,} rows and {len(FEATURE_COLS)} features to {destination}")


if __name__ == "__main__":
    main()
